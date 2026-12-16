# Agents.md — Guardian

Hand-off notes for AI agents (and humans). Read this first in a new session. `docs/ROADMAP.md` is the source
of truth for design decisions and the release plan; if this file disagrees with it, the roadmap wins. Keep both
current: they are the hand-off between sessions.

## What Guardian is
- An OIDC provider and account service, similar in function to Authentik: the single source of truth for
  accounts and group membership. Apps map groups to their own permissions.
- Named after the Guardians in *Zelda: Breath of the Wild*; the visual identity follows from that.
- Deployed to Kubernetes as one Helm release (frontend, backend, Postgres). Apps, usually in the same cluster,
  use it over HTTP.

## Hard requirements (do not trade these away)
- Open sign-up, rate limited.
- **Bounded staleness:** group changes, logout and disabling reach an app within its `access_token_ttl_seconds`
  (per app, at least 15 seconds). Every refresh re-checks session, account, app and groups. Back-channel logout
  makes it immediate for apps that support it.
- **No per-request calls from apps:** they validate JWT access tokens locally and call Guardian only to refresh.
- **Integration is "any OIDC library plus the `groups` claim"**, with an optional read-only machine API.
- Prometheus metrics. Helm chart with standard Ingress or Gateway API routing (works with Traefik; nothing
  Traefik-specific).

## Working with the owner
- Leave changes **uncommitted (staged)** so the owner can review them; the owner commits. Do not push or merge.
- Number questions so the owner can answer by number.
- Words: **sign-in pages** (served by the backend), **management UI** (the SvelteKit frontend) with the
  **account area** (`/account`) and the **admin area** (`/admin`), **Home** (`/`). Never "console": the owner
  read that as a terminal. The **CLI** (`guardian ...` via `kubectl exec`) is only for cluster operations.
- No warnings or refusals for legacy or removed settings before 1.0: nothing is deployed until then.
- Light mode is not wanted for now: don't build anything for it.

## Environment
- Owner works on Windows; repo at `D:\Projekt\Guardian`, branch `dev` (`main`, `implement-m1` and
  `oidc-refactor` are older).
- **Where things can run:**
  - **Cloud workspace:** PostgreSQL 16 (the chart and compose use 18; start it as the `postgres` user with `initdb` and `pg_ctl`; it is killed
    between turns, so restart it in each command that needs it), gofmt, Chromium with Playwright for
    screenshots. Node 22 and npm. No network except package registries (since 2026-11-20): npm reaches
    registry.npmjs.org only through the agent proxy, so clear the proxy bypass first:
    `export NO_PROXY= no_proxy= npm_config_noproxy=`. The preinstalled Go is too old: unpack `.tools/go1.27.4.linux-amd64.built-from-source.tar.gz`
    (SHA-256 `bb33e23bea0da87733b5f015a84f13a4be781b24905ee93d25f672c30545cf32`; built 2026-12-03 from the
    golang/go `go1.27.4` tag with Go 1.26, owner approved; it unpacks to `go/`) and put its `bin` first on
    `PATH`. The repo needs Go 1.27 (`crypto/mldsa`).
  - **Owner's PC shell** (`device_bash`, a Linux VM with the repo at `$HOME/mnt/Guardian`): git, python3, tar,
    gcc, node 22. No Postgres or Docker. Since 2026-12-13 it reaches **github.com** (not proxy.golang.org, not
    golang.org vanity paths), and the Go 1.27 tarball in `.tools` runs there (unpack to `$HOME/gt`).
    It also reaches registry.npmjs.org: for `npm run api` / `npm run check`, copy `frontend` and
    `docs/openapi.yaml` to `$HOME/fe`, `npm ci` there (never in the repo), copy back only what changed.
  - **Docker runs only on the owner's PC.** The owner checks the image, compose and the Grafana flow.
- **Go modules (since 2026-12-13):** fetched in the PC VM from their GitHub mirrors. Copy `backend` to
  `$HOME/bk`, append `replace` lines for the vanity paths (`golang.org/x/crypto => github.com/golang/crypto
  v0.58.0`, likewise `x/sync`, `x/sys`, `x/text`, `x/term`; `filippo.io/age => github.com/FiloSottile/age`,
  `filippo.io/hpke => github.com/FiloSottile/hpke`, `go.uber.org/multierr => github.com/uber-go/multierr`,
  `go.uber.org/mock => github.com/uber-go/mock`, `google.golang.org/protobuf =>
  github.com/protocolbuffers/protobuf-go`, `rsc.io/qr => github.com/rsc/qr`, each at the go.mod version), then
  `GOFLAGS=-mod=mod GOPROXY=direct GOSUMDB=off GOPRIVATE=* go mod tidy -e && go mod vendor`. Tar `go.mod`,
  `go.sum` and `vendor` (that go.mod has the replaces, so it is a scratch copy, never the repo's) and stage it.
  In the cloud keep it outside the repo and build with `-modfile=<scratch go.mod>`, the vendor dir symlinked
  into `backend/` (listed in `.git/info/exclude`). `.tools/cloud-setup/` on the PC holds `env.sh` (Go, Postgres
  and test settings), `minihelm.tar.gz` and the chart checks. New dependencies: still the owner's `go get`.
- **Build and test in the cloud:** `. env.sh` (from `.tools/cloud-setup`): `GOFLAGS="-mod=vendor
  -modfile=..."`, `GOPROXY=off GOTOOLCHAIN=local`, and `GUARDIAN_TEST_DB=1 DB_HOST=127.0.0.1 DB_USER=postgres
  DB_NAME=guardian_test`. Test packages take turns through an advisory lock, so `-p 1` is not needed.
- **Moving files:**
  - PC to cloud: `git archive` (or `tar`) into a file in the repo, `device_stage_files` it, delete it afterwards.
  - Cloud to PC: `git diff --no-renames --binary` into `/mnt/user-data/outputs/`, `device_commit_files`, check
    the SHA-256 in the VM, then `git -c core.autocrlf=true apply --index`. Check size or checksum after every
    `device_commit_files`: it has written a *previous* version of a file before.
  - Renames that only change letter case fail in a patch on the Windows disk; use `git mv` through a temporary
    name.
- **Git in the VM:** always `-c core.autocrlf=true` (the checkout has CRLF files). Deleting files, including
  git's lock and temporary files, needs `device_request_delete_permission` once per session. To commit (only
  when asked), use the latest commit's author: `-c user.name="$(git log -1 --format=%an)" -c
  user.email="$(git log -1 --format=%ae)"`.
- Review diffs for the owner go in `.tools/review/` (git-ignored); delete them once the work is committed.

## Status (2026-11-20)
- **0.1 is done.** Everything up to and including the sign-in pages, Home, single-app groups and the Grafana
  check is committed (`632a0d4`). The owner ran the Grafana flow with Docker: admin signs in as Grafana Admin, an
  account without groups is refused, a `grafana-viewers` member signs in as Viewer, removal from the group
  refuses the next sign-in, and Grafana's sign-out goes through Guardian's.
- **0.2 is built and committed (`d3ec55a`)** but not installed: the cluster is not ready. Decided 2026-11-19:
  the image comes from the owner's own registry (no publishing until 0.5); staging uses a Gateway API HTTPRoute
  and the bundled Postgres.
  - **Part 1, the chart.** `charts/guardian` (see `docs/INSTALL.md`). There is no `helm` in
    either workspace: templates are checked with a scratch renderer (since 2026-12-14 Go text/template with the
    real sprig v3.2.3, fetched from GitHub; `.tools/cloud-setup/minihelm.tar.gz`, `render.sh`, `check.py`;
    not in the repo), the schema with Python `jsonschema`. `.github/workflows/chart.yml` runs
    the real `helm lint`, `helm template` and kubeconform. Keep the chart to the functions it uses now, or check
    new ones carefully.
  - **Part 2, backup and restore.** `internal/backup` (format, dump, restore, verify,
    decrypt) and `cmd/guardian/backup.go`; documented in `docs/INSTALL.md`, "Backup and restore". Encryption with
    `filippo.io/age` (vendored 2026-11-19); a backup's payload decrypts with the `age` CLI too.
  - **The cluster is not ready (2026-11-19):** carry on with local development; chart features beyond part 1
    (including the email settings) wait until the owner's cluster is.
- **Polish after 0.6** (2026-11-21, owner trying the UI with Compose `--profile ui`): new-group form puts
  Display name first and suggests the key from it; metrics expanded (below, and `docs/METRICS.md`). Owner
  commits; check `git log` for what is in.
- **Added to 1.0 (2026-11-21):** group copy (A29), `acr_values=mfa` (A31), app admins (A32 with A15-A24):
  `app.owner_group_id`; `api/app.go` `appAccess` mirrors `groupAccess` ("admin" or "owner:<key>" as `via`);
  app routes, `/audit` and `/scopes` are user routes whose handlers check. `db.AppAdminVia`,
  `AppsAdministeredBy`, `GroupSummaries`. Frontend: `Frame` takes `admin` (from `adminHref(me)`); the admin
  layout sends app admins to `/admin/apps`. Proof of work (V9): `web/pow.go`, the `pow` template in
  `layout.html`, the solver at the end of `guardian.js`; e2e `postForm` answers puzzles like the script does
  (`pow=-` sends none) and `web.PoWMax` is 200 there.
- **Groups (2026-11-21):** `hidden`, `join_by_default` on `user_group`; emails E7/E8 carry a `Footer` instead
  of the security-email line; `withDefaultGroups` wraps every account INSERT.
- **Access requests (A33, 2026-12-15; were group requests, owner's redesign):** people ask for an **app**,
  never a group ("reduces risk of accidentally granting elevated privileges"); whoever decides picks the
  group. `app.requestable` (only meaningful with `access_rule = 'groups'`; turning it off or the rule to
  anyone withdraws open requests in `SetAppAccess`); table `access_request` (`group_id` set on approval).
  Store `store/requests.go`: `requestableApp` condition (requestable, enabled, groups rule, not a member of
  a linked group, not an owner of one), `decidesFor` (owner of a linked group only; owner: "Owner groups should only be the ones to approve/deny as they control"; app admins as such neither told nor see; admins see all),
  `OfferedGroups(acct, app, admin)` (linked groups it owns; all for admins; `other_apps` per group),
  `AccessDeciders` (each linked group's owner group, admins for unowned/admin-owned ones;
  admins when nobody; `ByAdmin` picks kind `access_request_admin` vs `access_request`). `account/requests.go`:
  `AskForAccess`, `DeciderFor` → `Decider{Admin, Groups}`, `DecideRequest`. API `GET/POST /me/access-requests`,
  `DELETE /me/access-requests/{request}`, `GET /access-requests`, `POST /access-requests/{request}`
  (`{approve, group_id, expires_at}`; non-deciders get 404 before any body check; approving into a rights
  group → `rightsReauth`). `/me/home` has `requests_to_decide`. UI: AC10 `/account/requests` (decide, own
  requests, ask), Home attention row, the switch in AD8 Access; the no-access page posts `app`. Only an admin
  can meet a request with no groups to offer (app without linked groups): deny only. `GroupSummary.Managed` (owners other than the admins'
  group) drives AD8's heads-up when the switch is on and no linked group is managed (owner: that case is fine,
  just warn; requestable is off by default).
- **Red-team fixes (2026-12-17):** `account.VerifySecondFactor` also counts `mfa-day:account:` (20/24h,
  authenticator codes only) → `ErrTooManyToday` (handled in web/mfa.go, web/email.go, api/account.go reauth);
  `account.WrongSecondFactorAfterPassword` (signin flow only, `mfa-alert:account:` once/24h) sends E16
  `mail.PasswordRightCodeWrong` (always sent). `account.ChangeOwnPassword` → `db.ChangePasswordEndingOtherSessions`
  (one tx). NOTES.txt warns when hops > 0, proxies.trusted empty and publicFrom empty. minihelm `-notes`
  renders NOTES.txt (its `--set a[0]=` does not index: use `-f`).
- **Waiting reminders (2026-12-16, owner):** kind `access_request_waiting` (admin panel, E15); days in
  `notification_schedule.waiting_days` (1-30, default 3, `defaultWaitingDays`); `access_request_alert`
  (request, admin) so each request reminds each admin once; `db.ClaimWaitingRequests` claims in one
  statement, `account.AlertWaitingRequests` runs before `SendDueSummaries` in the summaries round. Home's
  `requests_to_decide` for admins = `decidesFor` OR `adminsTold` OR `waitingFor` (none of the latter when the
  kind is off). Requests (AC10) still lists everything for admins.
- **ES256 per app** (2026-11-21): `app.signing_alg` (RS256 default); store functions for signing keys work per
  algorithm; `LogoutTarget` carries the alg. `keys rotate --alg`. Changing `00001_init.sql` changes the schema
  revision: the test database (and the owner's Compose volume) must be recreated.
- **Security review fixes (2026-11-21, list in ROADMAP "1.0: release"):** `auth.Seal(kind, ...)`/`Open(kind, ...)`
  bind a kind as AAD ("mfa-flow", "totp-setup", "pow", "passkey"). Attempt limits count first (`RateLimitHit`,
  then `n > limit`) and successes reset or refund (`RateLimitRefund`). Limit keys use `httpx.LimitAddress`
  (IPv6 → /64). Sign-in keys: `login:account:<id>:ip:<addr>`, `login:ip:<addr>`, account-wide
  `login:account:<id>` (PoW after `PoWAfterAccountFailures`). `/authorize` forces the form for `prompt=login` or
  exceeded `max_age` and adds `login_after` (Unix ms) to the return URL; `/login?again=1` shows the form despite a
  session. `httpx.Authenticate` refuses everything but `GET /me` and `PUT /me/password` with
  `password_change_required` for temporary passwords (`Session.MustChangePassword` from `liveSession`). Admin
  takeover actions and `/me/export` call `RequireReauth` (the data page downloads through the API client).
  App admins: `is_first_party`, `scopes` and `backchannel_logout_uri` are admin-only (`AppSettings` `locked`). Sign-up with a taken
  address sends E9 (`mail.AddressHasAccount`) and looks like success. Tests: `e2e/hardening_test.go`.
- **Notifications (U21, 2026-11-21):** `web/notifications.go` has the kinds (`NotificationKinds`, panel
  owner/admin), `notify(acct, kind, title, link, compose)` (off / now / daily → `notification_pending`), and
  `StartSummaries`/`SendDueSummaries(now)` (slot = latest chosen hour in the account's zone; only items older
  than the slot trigger it). Tables `notification_setting`, `notification_schedule` (backed up),
  `notification_pending` (not). API `GET/PUT /me/notifications`; page `/account/notifications` (AC9). E9 and E10
  are new emails; E7 takes the settings link. Kinds for requests: `access_request` (owner panel: group owners) and `access_request_admin` (admins, for what nobody else decides).
- **CI triggers:** backend/frontend/chart run on push to `main`, on pull requests, by hand and from release
  (`workflow_call`); a push to a branch with a PR runs once. Concurrency groups are named per workflow
  (`backend-…`), never `github.workflow` (that is "release" when called). Chart helpers: pod labels from
  `guardian.labels` already hold `app.kubernetes.io/instance`, so `guardian.databaseClient` must not repeat it
  (kubeconform refuses duplicate keys); the scratch `minihelm/check.py` now refuses them too.
- **Apps without a secret (M3 to M7, 2026-11-21, for Mastro):** `refresh_mode` stable (confidential, enforced
  by a CHECK) / rotating (public default) / none. `store.RotateRefreshToken` (O4: one row per sign-in,
  tokens `rt1.<id>.<seq>.<HMAC>` under `key_sealed` (keyring AAD `refresh_token.key_sealed:<id>`, in
  encryptedValues/ReplaceEncryptedValue), row lock, seq/rotated_at; grace by the DB clock; older genuine token
  revokes the sign-in, made-up = invalid_grant;
  `token.reuse_detected`, reason `refresh_token_reused`); `settings.Get().RefreshReuseGrace` (`REFRESH_REUSE_GRACE`,
  0 to 5m, chart `config.tokens.refreshReuseGrace`). Revoke by family. `httpx.ValidAppRedirectURI(raw, native)` and
  `httpx.RedirectURIMatches` (loopback IP any port). `oidc/cors.go`: discovery/JWKS `*`, token/userinfo/revoke
  for redirect origins (`corsApps`, narrowed per app by `corsForApp`), never credentials.
  `backchannel_logout_uris TEXT[]` (max 10, admin-only), notices unnest it. Tests: `e2e/publicapps_test.go`.
  Mastro's requirements: `D:/Projekt/Mastro/docs/oidc-integration.md`.
- **Second security review (2026-11-30):** five batches, listed in ROADMAP "1.0: release". Batch 1 done:
  `updateApp` guards redirect/post-logout/back-channel URIs, first-party, scopes, require_mfa and owner
  (Guardian admins only, and `RequireReauth`); `rightsReauth` (api/groups.go) for members of guardian-admins
  and groups that own groups or apps (`store.GroupGrantsRights`); reauth on app create/delete, secret
  rotation, group delete, group owner change, username rename; `ErrOwnerJoinsByDefault`
  (`owner_joins_by_default`) in CreateGroup/CopyGroup/UpdateGroup and `validOwnerGroup`; machine API claims
  limited to consent for non-first-party apps, active accounts only. Tests: `e2e/rights_test.go`.
  Batch 2 done: `httpx.NativeRedirect`, `RedirectURIMatches(..., anyPort)`; authorize `confirmParam`
  (sealed "native-confirm", single use via `UseChallenge`), `Page.Confirm`/`RedirectTarget` in consent.html;
  `login_after` sealed ("login-after"); `finishSignIn` renews a same-account session (`httpx.RenewSession`,
  `store.RenewSessionSignIn`) or ends another's (`endSession`); logout hint needs `sid` = session; email
  `confirmPage` (GET, button, template confirm.html) and `confirmSubmit` (POST), `/confirm?token=` allowed in
  `SafeReturnTo`. e2e helpers `b.confirm(link)` and `b.continueNative(v)` (authorizeCallback presses Continue).
  Batch 3 done: `config.TrustedProxies` (`TRUSTED_PROXY_CIDRS`, chart `proxies.trusted`) checked in
  `httpx.ClientIP`; `auth.Busy()` (maxWaitingHashes 32) → 503 in login, `web.ErrBusy` in CreateAccount;
  `internal/logout` (`logout.Send`, used by api/web/oidc after commit) `logoutQueue` + 8 workers, `enqueueLogout`, retries via AfterFunc; `mail` 4 workers,
  retries via AfterFunc; `maxParamLen` 512 for state/nonce; `MaxHeaderBytes` 64 KiB; `oidc.CORSCacheFor`
  (0 in e2e).
  Batch 4 done: `session.confirmed_at` (httpx `ctxConfirmedAt`, `RecentlyAuthenticated`) moved by sign-in,
  renewal and `Reauthenticate`; `auth_time` only by sign-in/renewal; `StepUpSession` moves neither.
  `authorization_code.refresh_family` set in `ConsumeAuthCode`; a used code again → `ErrCodeReused` and its
  family revoked (`token.code_reuse_detected`). `SaveRefreshToken(hash, family, ...)` ("" = own family) for stable,
  `NewRotatingRefresh(family, ..., keys)` for rotating; the row id is the family.
  `issueTokens(..., newRefreshFamily, refreshToken)` checks require_mfa and `liveScopes` (app scopes ∩
  consent unless first-party; no openid → `consent_withdrawn`). Replaced tokens deleted only once their
  session is revoked or expired. Tests: `e2e/tokens_test.go`; e2e `ageSessions` ages both times.
  Batch 5 done: export hides others' IPs; `auth.HashRecoveryCode` = argon2id (fixed params, salt from
  account id, through `deriveKey`); `typedOneOf` compares normalised codes; `SendConfirmation` always makes
  the token and sends E9/E11 (`mail.AddressAddedElsewhere`) for taken addresses, `same_email` 409; audit
  `?username=` unknown → empty for app admins; `VerifyKey` unlimited, recovery codes own limit
  (`mfa-recovery:account:`, 20); `httpx.HSTS`; `DB_SSLROOTCERT`, `quoteDSN` quotes everything, chart
  `database.external.caSecret/caKey`, default `verify-full`; `auth.CommonPassword` (list in
  `common_passwords.txt`), `web.PasswordProblem(p, username)` replaces ValidPassword, api
  `passwordRefused`; `BootstrapAdmin` checks while `db.AdminPasswordUnset`. `mail.Capture.WaitCount`.
- **Re-review before 1.0 (2026-12-01):** report in scratchpad `security-review-3.md` (not in the repo).
  Fixed: `resetSubmit` peeks the token, `reset:ip:` limit 20/h, `auth.Busy` before hashing;
  approving a request into a rights group uses `rightsReauth`; `voidResetLinks`
  (store/tokens.go) in UpdatePasswordHash, SetPasswordByAdmin, UpdateAccount(email), RemoveEmail, RemoveMFA,
  ConfirmEmail; login counter for unknown names `name:`+`auth.KeyedHash`; `ConsumeAuthCode(hash, appID)`;
  `ErrRequesterUnavailable` (409 requester_unavailable), DeleteAccount withdraws open requests; API router
  sets no-store + nosniff; `mail.PlainText` for names (profile check) and request messages, E7 quotes the
  message. Tests: `e2e/rereview_test.go`. Remaining notes are in ROADMAP section 6.
- **Fourth review (2026-12-02):** six area reports + two verifications in scratchpad
  `security-review-4-*.md` (not in the repo). Batch A done: `server.SetMemoryLimit` (cgroup, 75 %, called
  first in main), lazy `dummyHash`; `httpx.MaxBody` 1 MiB; login: ip counter first, per-address counter on
  the typed name (`login:name:<KeyedHash>:ip:`), `login-ok:account:` 20/window; api `hashingBusy`; honeypot
  audit once/address/hour, `authorize.denied` once/account+app/hour, consent audit only when it grows;
  `recipientAllowed` 3/address/hour (E1/E9/E11); forgot work in a goroutine; logout `startDelivery` (2 per
  URI) and a token signed per attempt; `ALLOW_INSECURE_ISSUER`. Tests: `e2e/availability_test.go`.
  Batch B done: api `factorGuard` (mfa_required once the account has a factor, then RequireReauth) on all
  /me/mfa change routes; web `startReplacingSession` for sign-in, sign-up and confirm; RemoveFactor (last)
  and RemoveAllTOTP void reset links; resetSubmit peeks the link first and checks the username; restore
  needs reauth; rightsReauth before the account lookup in add-member; listApps/listGroups need MFA when
  non-empty for non-admins; `mail.AccessRequested(to, username, displayName, ...)`; KeyName uses PlainText.
  Tests: `e2e/accounts_test.go`.
  Batch C done: `activate` wipes the retiring key's private part (CHECK: NULL iff retiring/retired);
  EmergencyRotate retires retiring too; table `keyring_replica` (not backed up) + `db.ReportPrimaryKey` in
  MaintainKeys (re-encrypt only when agreed), CLI `keys reencrypt` checks `ReplicaPrimaryKeys`;
  `CheckKeyring` trial-decrypts one value per id (`Keyring.decrypt`); ParseKeyring errors by entry number.
  Batch D done: userinfo uses `liveScopes` + access rule + require_mfa; `authRequest.HintSub` (prompt=none
  and another user → login_required); request/request_uri/response_mode/prompt=none-combo refused;
  `authorizePost` 303 → GET; discovery fields. Tests: `e2e/oidc_r4_test.go`.
  Batch E done except AUTHZ1/AUTHZ6 (owner's decision pending): chart `networkPolicy.publicFrom`, Postgres
  egress [], tmp sizeLimit 64Mi, admin password secretKeyRef optional; `backup.SplitDeletions` for
  `restore --apply-deletions -`; workflows pinned by SHA (tag in a comment), read-only permissions,
  persist-credentials false, `.github/dependabot.yml`; UI on nginx stable-alpine; compose 127.0.0.1:3001 and
  `${KEY_ENCRYPTION_KEYS:-dev}`; INSTALL section 6. Minihelm check.py gained publicFrom/egress checks.
  AUTHZ1/6 done (owner's choice): `app.member_details` (schema, App.MemberDetails, setAppAccess field, admin
  only, reauth to turn it or machine_api on); `machineUserJSON` basics (preferred_username, name, groups) for
  all, full claims if member_details, first-party + `db.HasUsedApp`, or consent; sign-up notice; admin app
  page "Members' details" switch.
- **Optimisation review (2026-12-03):** reports in scratchpad `opt-review-{speed,efficiency,refactor}.md`.
  Owner: do O1, O2, O3, O5 in order; O4 (rotating refresh storage) later; remove POST /api/v1/signup; last_seen
  written sparingly is fine (built as: touch when older than min(1h, idle/2), idle check against idle + that,
  `store.touchEvery`/`idleSeconds`; a plain hourly touch would end active sessions under a short idle timeout). O1 done: GetLiveSession by `s.id`; BootstrapAdmin checks AdminPasswordUnset first;
  store `encryptedValues` + EncryptedValuesNotUnder/OneEncryptedValuePerKey/ValuesPerKeyID; ListAudit UNION
  ALL arms + audit indexes + BRIN; web `assets` map (versioned CSS urls, ETag/304, gzip); UI precompress +
  gzip_static; indexes; SetConnMaxIdleTime; Busy on password page; dead code/schema removed.
  O2 done: `store.GetGrant` + `oidc.liveAccess` (token + userinfo), `db.ScopeClaims` cache, TrackSessionApp
  only at code exchange; `store.MachineMember` (GetMachineMember, ListAppGroupMembers one query);
  `Session.Username`/`IsAdmin` read by liveSession ($3 admin key) → `httpx.IsAdmin(r)` replaces
  `db.IsAdmin(AccountID(r))`; `store.MeSummary` + `roleFlags(param)`/`requirementReason`;
  `SecondFactorNeeds`; `CountLoginAttempt`/`LoginSucceeded`, `RateLimitRefund(key, window, more...)`;
  metrics: accounts+factor one pass, sessions+app sessions one CTE. `GetLiveSession` is now used only by
  tests (O5 may drop it).
  O3 done: `store.RunAlone(ctx, lock, fn)` (pg_try_advisory_lock on its own conn) for cleanup and summaries;
  AdvanceSigningKeys uses pg_try_advisory_xact_lock (skips the round); lock keys in `store/alone.go`
  (727275-727277). Next O5, then plan post-quantum (CNSA 2.0, owner asked 2026-12-03), then O4.
  O5a done: REF14 (API sign-up gone), REF2 (`app.machine_api`, `App.AllowsGrant`, SetAppAccess takes
  machineAPI/memberDetails pointers), REF3 (UpdateApp/UpdateAccount one COALESCE UPDATE), REF5 (no
  `email_verified_at`; UpdateProfile/UpdateUsername gone, tests use `testutil.SetProfile`).
  O5b done: api `delegated`/`listDelegated` (api.go), `appSettings.problem(public, creating)` + `deref`,
  web `CountReauthAttempt`/`ReauthPasswordOK`/`ReauthSucceeded` (one `reauthLimit`/`ReauthAttemptWindow`, now in `account`), `refuseSilently`
  in authorize, finishSignIn one tail, `web.SetOwnPassword`. Skipped from REF8: a generic store.Limit type
  (little gain).
  O5c done: `internal/logout` (Send, SetKeys via oidc.SetKeys; web injection gone; RevokeSession returns
  []LogoutNotice); `cmd/guardian/cli.go` (cli fail/usage, `change` flags/problem/confirmed/audit,
  `connect`), keys.go/backup.go one func per subcommand.
  O5d done: frontend `#lib/profile.ts` (profileFields, changedFields), `LocaleZoneFields.svelte`,
  `isCancelled` in api/client.ts; e2e helpers names/items/usernames/sessionAMR in helpers_test.go. O5 is
  complete. Next: O4 (rotating refresh storage).
- **Hosted images (2026-12-03, owner: uploads only, picture claim = Guardian URL):** `media` table (id = 32
  random chars, content_type png/jpeg, bytea ≤ 1 MB); `account.picture_id`, `app.logo_id` (FK ON DELETE SET
  NULL); SQL gives `'/media/' || id` as picture_url/logo_url. `internal/media` (Prepare(ctx, …): png/jpeg/gif,
  ≤ 5 MB, `decodedSize` (pixels × (own bytes + 4 for the RGBA copy)) ≤ 128 MiB, one at a time (`opening`, wait
  5 s → ErrBusy), box-filter to ≤ 512 px, PNG if any alpha else JPEG 85). Uploads: 20/hour per uploader
  (`image-upload:account:`); the UI shrinks PNG/JPEG to 512 px first (`ImageUpload.svelte`; owner: spare the server the scaling), the server still decodes and re-encodes every upload (untrusted, strips metadata). Found
  2026-12-17: a 0.3 MB 16-bit PNG used to allocate 479 MB. `store.SetImage/RemoveImage(owner
  "account"|"app", id, ...)`, `GetImage`, `pruneMedia` (orphans > 1 h). API `PUT/DELETE /me/picture`,
  `/accounts/{account}/picture` (admin), `/apps/{app}/logo` (appAccess); raw body. `web.serveMedia`
  (`/media/{id}`, nosniff, CSP sandbox, immutable, CORP cross-origin). CSP img-src `'self' data:` (sign-in
  pages and vite.config). Frontend `ImageUpload.svelte`, client `file` option. Erase/RemoveApp delete the
  image first. Backup table `media` first.
- **Passkey-only (2026-12-03, U22):** `Account.HasPassword` (`password_hash IS NOT NULL`, last column of
  accountColumns). `store/passwordless.go`: RemovePassword (locked SELECT, needs a webauthn key),
  ResetWithPasskey (link + new key + revoke sessions). RemoveFactor refuses the last key without a password
  (ErrLastPasskey → 409 last_passkey); RemoveMFA/resetAccountMFA refuse passwordless (409 passwordless).
  `seededAdminWaiting` SQL condition keeps the bootstrap from re-setting a passkey-only admin. API
  `POST /me/password/remove` → passkey login options (discoverable, no username), `/finish` must sign in
  to the same account. Reset page (web/email.go resetPage/resetWithPasskey): no password and no
  `?password=1` → passkey registration (+ TOTP/recovery code if the account has one; code checked after
  the key, before the link is used). Emails E12 PasswordRemoved, E13 PasskeyRecovered. e2e
  `passwordless_test.go`.
- **Hardening batch (2026-12-03, from the 1.x list):**
  - U23 new-sign-in email: `known_device` table (cookie hash), `web/devices.go` (`guardian_device` cookie via
    `httpx.CookieName`, `rememberDevice` in finishSignIn; sign-up/confirm register without email), E14
    `mail.NewSignIn`, notification kind `new_sign_in` panel `security` (now/off only, daily = 400).
    `httpx.DescribeUserAgent` moved from api. e2e `newdevice_test.go`.
  - `guardian_administrators` gauge (store MetricCounts.Admins) + METRICS.md alert.
  - `login_after` sealed with `requestHash` (client_id, redirect_uri, state, nonce, code_challenge).
  - Rate limits sliding (`store/ratelimit.go`: prev window weighted, ceil); `RateLimitFirst` for once-per-
    window audits; maintenance keeps 2 days; LOGIN_FAILURE_WINDOW ≤ 24h.
  - Backup signing `backup/sign.go`: manifest `signed_with`, last plaintext row `{"t":"$signature",...}`,
    HMAC-SHA-384 with `Keyring.DeriveKey(id,"backup signature")` (HKDF-SHA-384). Restore refuses
    (`ErrUnsigned`) unless `--allow-unsigned`.
  - Chart: bundled Postgres TLS (`database.bundled.tls.mode` generate|secret|disabled), helpers
    `guardian.pgTLSGenerated` (lookup + genCAWithKey, cached in `.Values.__guardianPgTLS`, renews < 1 year),
    `templates/postgres/tls.yaml` (Secret + hba ConfigMap). minihelm got stub crypto/lookup funcs.
  - Reset reasons: `mail.ResetReasons` codes locked_out/lost_security_key/asked_by_user; API body
    `{reasons: []}`; CLI reset-all keeps operator text (`TwoFactorResetForAll`). Audit key names now
    `key_name`, stripped on erase.
  - CI kind install needs `ALLOW_INSECURE_ISSUER` (fixed in chart.yml).
- **form_post + introspection (2026-12-05, M8/M9):** `authRequest.ResponseMode` parsed first in
  parseAuthRequest; every answer to the app goes through `answerApp` (query redirect or template
  `formpost.html`, auto-submitted by guardian.js `form[data-autosubmit]`; CSP has no form-action on purpose).
  `oidc/introspect.go`: confidential apps only, own tokens only, else `{"active":false}`; access tokens via
  parseAccessToken + liveAccess, client_credentials tokens need `app.MachineAPI`, stable refresh tokens via
  GetRefreshToken; `rt1.` never active. e2e `formpost_introspect_test.go`.
- **Conformance suite (2026-12-05):** first run (2026-12-06) stopped at oidcc-login-hint: the 21st sign-in of
  the one `conformance` account hit `signInsPerAccount` (20 right passwords per window); the compose file now
  sets `LOGIN_FAILURE_WINDOW: 5s`. `[conformance]` in the newest pushed commit's message runs only it (other
  workflows' jobs have an `if` that skips that push on a branch; conformance.yml listens to every push and skips
  the rest). INTERRUPTED within a second = a browser task met an unexpected URL.
  Second run (2026-12-06): basic plan finished; fixed acr_values "password mfa" forcing two-factor (only "mfa"
  without "password" does), a login_hint mismatch re-asking right after the sign-in it caused (`justSignedIn`
  from login_after), the request-object redirect test needing the broken-link browser override, and
  `mkdir -p results` (export failed without it). Results artifact: run page > Artifacts > conformance-results.
  Third run (2026-12-06): basic + config clean (warnings only); form_post plan failed the unsigned request object
  test (response_mode/state only inside the object) -> `requestObjectDelivery` reads them unverified for the
  refusal. Known, accepted warnings: ML-DSA (AKP) keys unusable by the suite, email in the ID token, no
  `claims` parameter, access tokens survive code reuse (stateless JWTs), userinfo POST body unsupported.
  Logout plan: no-id-token-hint, no-params, no-post-logout-redirect-uri and only-state expect the signed-out
  page (no redirect): they use signOut(issuer, true) in tools/conformance.
  Fourth run: all plans ran. Back-channel logout URI only on app conformance-bc (out/guardian-backchannel.json,
  plan 5): notices to the other plans' tests were refused, retried into later tests, and broke them. Known
  warnings and skips are in conformance/expected-*.json with reasons ("*" matches; an entry counts as used once).
  Fifth run (2026-12-06): all five plans pass. New warnings or skips fail the run: fix or list them with a reason.
  `.github/workflows/conformance.yml` (SUITE_TAG pinned; release.yml needs
  it), `conformance/` (compose joined with the suite's docker-compose-prebuilt.yml, nginx TLS proxy for
  guardian.test, certs.sh throwaway CA also re-certs the suite's nginx so Guardian's back-channel trusts it via
  SSL_CERT_FILE, expected-failures/skips.json: unused entries fail the run too). `backend/tools/conformance`
  makes account + 2 apps (RequirePKCE false) and writes out/guardian.json with browser tasks. Suite source:
  GitHub mirror openid-certification/conformance-suite is cloneable from the cloud box (GitLab is not).
  `app.require_pkce` (M10, CHECK app_pkce_public); token endpoint refuses a verifier for a code without a
  challenge. `resolvePostLogoutRedirect`: an unverifiable hint → no redirect.
- **Errors and trace ids (2026-12-08, owner: one error helper with a list of reasons, a trace id in every
  output, stack traces; API errors descriptive for developers; reference everywhere; broken-link details
  shown; no PrometheusRule).** `internal/fault`: `Reason{Code, Status, Message}` in `catalogue.go` (messages
  for people, never API fields: `TestCatalogue` parses the file and checks), `Problem` = reason + `Detail`
  (developers) + `Cause` (logged only); `Reason.With(detail)`, `.From(err)`; both are a `fault.Failure`.
  API: `httpx.Fail(w, r, failure)` writes `{error, message, detail, trace_id}` and logs 5xx with cause, route,
  stack (`httpx.LogProblem`, `fault.Stack`); `httpx.Error/ErrorCode/StatusCode` are gone. Pages: `web.Fail(w,
  r, failure)` / `web.serverError(w, r, err)` render error.html with heading (`errorHeadings` by code),
  message, Reference, and Detail only for `broken_link` (`authError.Detail` names the redirect_uri / client).
  Sign-in page texts are `fault.X.Message`. `internal/trace`: ids, `With/ID`, `FromParent/Parent`
  (traceparent), `LogHandler` (adds trace_id to records logged with a context; main and e2e wrap their
  handler). `httpx.Trace` (first middleware: X-Trace-Id, keeps a valid incoming traceparent) and
  `httpx.Recover` (replaces chi's Recoverer; pages via `httpx.PanicPage`, set by web). Request handlers log
  with `slog.*Context(r.Context(), ...)`; helpers that queue mail take a ctx (`mail.Enqueue(ctx, m)`,
  `logout.Send(ctx, notices)`, `account.SendConfirmation(ctx, ...)` and friends). OAuth errors carry trace_id;
  server_error descriptions name it (`oauthFailed`, `tokenFailed`, `authorizeFailed`). Mail metrics:
  `guardian_mail_total{status=queued|sent|failed|dropped}` + `guardian_mail_in_queue` (was mail_sent_total /
  mail_queue_depth). UI: `ApiError(status, code, message, detail, traceId)`, `messageOf` adds the detail for
  invalid_request and "Reference: <id>" for 5xx; `App.Error.reference` on +error.svelte. Chart:
  `terminationMessagePolicy: FallbackToLogsOnError` on every container, NOTES says where to look. New
  reasons go into the catalogue; never write an error body by hand. Requirement P9.
- **Testing review + sample app (2026-12-07, owner asked: review tests; start a minimal app to integrate).**
  New tests: `e2e/csrf_sweep_test.go` (every public POST form found from `server.PublicRouter()`, minus OIDC
  and `/api/`, refused without/with a wrong token; a new form must get an entry in its map or the test fails),
  `TestE2EAConsentPostIsCheckedAgain`, `e2e/limits_test.go` (reset limits per network; `fill(t,key,n)`
  preloads a rate-limit counter), `logout/delivery_db_test.go` (retries with fresh jti, gives up after 4, no
  redirects; `deliveryKeys(t)`), CORS tests in `oidc/oidc_test.go`. Sample app (owner's answers: Go stdlib,
  all features, registered automatically, run by the e2e tests): `backend/sampleapp` (app.go sessions/API/
  refresh, oidc.go discovery/JWKS/token/verify, flows.go pages/step-up/logout/back-channel), binary
  `cmd/sampleapp` (env GUARDIAN_URL, APP_URL, LISTEN, CLIENT_ID/SECRET or CREDENTIALS_FILE, READER_GROUP,
  WRITER_GROUP). It must import nothing of Guardian's (`TestTheSampleAppImportsNothingOfGuardians`). e2e
  `e2e/sampleapp_test.go`: `startSampleApp` registers through `api.Register`, maps guardian.test to pubSrv in
  the app's transport (`toGuardian`, which can also play "Guardian down"), moves the app's clock
  (`env.advance`; reset `offset` before new sign-ins or fresh tokens look expired), `browser.visit` follows
  redirects across app and Guardian (signs in, passes /mfa, allows consent). Registration: new CLI
  `guardian apps create --file F|- [--if-missing] [--credentials-file P] [--execute --reason]`
  (`cmd/guardian/apps.go`; `api/register.go` `ParseRegistration`/`Register`, sharing `createAppRequest.prepare`
  and `.add` with `POST /apps`; requirement P8). Compose: `sampleapp-register` (runs the CLI with
  `docker/sampleapp.json`, writes `/home/nonroot/sampleapp.env` in volume `sampleapp-credentials`; its
  db.Open migrates under goose's lock, so it needs no healthcheck on the backend) and `sampleapp`
  (`network_mode: service:backend`, so localhost:3001/3007 work both ways; port 3007 published on backend;
  Dockerfile target `sampleapp`, before the final stage). Not run with Docker here (images cannot be pulled);
  smoke-tested with the binaries against a local Postgres. Docs: `docs/LOCAL-SAMPLEAPP.md`, M13.
- **Fifth review (2026-12-08, security + code, 7 agent reports in scratchpad `review5/`, not in the repo).**
  Owner's answers: broken-link page keeps app name and reason but not the redirect_uri; always accept a
  caller's traceparent but keep Guardian's own id (`trace.WithCaller`, logged `caller_trace_id`); only admins
  change group links on apps with `member_details` (`fault.MemberDetailsLinks`); release protection (INFRA-4)
  later. Done: signed deletion logs (`GUARDIAN-DELETIONS 2`, `backup.ReadDeletions(r, ring)`, nil ring =
  --allow-unsigned; `OlderThanItsName` refuses renamed files; restore keeps a permanent admin), reauth for
  owner group on create/copy, owner lookup misses limited, nonce required without PKCE, form_post needs web
  URI, `authorization_code.reused_at` + born-revoked refresh tokens, CORS only for public apps, sealing and
  keyed-hash keys derived (`DeriveKey` labels "sealed for the browser", "keyed hash"), idle sessions pruned
  from last activity, `notification_pending.about` cascade, CLI checks keyring in `connect`, `AddApp` in one
  tx, credentials file 0600 via rename, `httpx.Recover` aborts once the answer started (order Trace, Metrics,
  Recover), readyz logs once per change, DB errors never mapped to client errors, one status per error code
  (catalogue test), `web.Background`/`WaitBackground` for detached work, delegated routes check permission
  before validating the body (sweep in `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt` uses real ids), sample
  app step-up with `max_age=0` and an `auth_time` check. Infra: DB_SSLMODE defaults to verify-full off this
  machine (compose sets disable), `BACKUP_S3_CA_FILE`, admin-initial-password key required, nginx access log
  off, Dependabot gomod/npm. Not done: base images pinned by digest (no registry access here; owner pins with
  `docker buildx imagetools inspect`), INFRA-4. Next: frontend polish review.
- **Frontend polish review (2026-12-09, 6 agent reports in scratchpad `ui5/review/`, not in the repo).**
  Owner's answers: ask "Leave without saving?"; new password before two-factor setup, as few steps as
  possible, two-factor stays optional for users; "owners" everywhere; the sign-in page names the app; the
  inbox page shows the full address; all in one batch. **Phone navigation: option A (one bar + account menu
  + a chip row) is built and chosen for now (2026-12-09). The owner wants to try C (a section picker) later:
  mockups in scratch `ui5/phone/`; build it as an alternative to compare, not a silent swap.** Patterns in the UI now:
  - `lib/actions.svelte.ts` `actions()`: one action at a time, `run(at, fn, {ok, refresh, errors})`, results
    shown by `Notice.svelte` filtered by `at` (role status/alert, visually hidden when empty, so layout does
    not move). Use it for every button that calls the API.
  - `lib/unsaved.svelte.ts` `guardLeaving(() => dirty)`; `lib/forms.ts` `focusFirstInvalid`, `focusId`.
  - Paged lists keep the page in the URL: `lib/paging.ts` (`listUrl`, `pages`, `prev` params with `_` for
    the first page) + `Pager.svelte`. Filters change the URL, never local state.
  - `api/client.ts`: `signal` for cancellation (`ApiError(0,'cancelled')`, silent), unreadable 2xx is
    `bad_response`, 401 on GET → `/login?reason=expired`, on a change → a dialog "You were signed out".
  - Detail pages are wrapped in `{#key}` layouts so moving between two accounts/groups/apps resets state.
  - Error pages per area (`+error.svelte` with `ErrorCard`), `hooks.client.ts` for unknown errors.
  - `.tbl.cards` turns tables into cards on phones (cells need `data-label`).
  Backend: `mfaFlow.NewPassword`/`Steps` (`web/mfa.go`), `/password` works inside the flow without a session,
  step-up "Not now" keeps the session (`mfaCancel`), `renderSetup(..., reuse)` keeps the secret after a wrong
  password, `?reason=expired` on `/login`, `appSigningIn` names the app, `status=pending` filter, CHECK
  `account_erase_after_set`, emails' `NotMeLabel`/`Why`. Sign-in CSS tokens renamed `--glass-field`,
  `--glass-tile`. Tests: `e2e/polish_test.go`. Review stack: `ui5/up.sh` (Postgres, SMTP sink, backend :3001,
  Vite :3000), `seed.js`, `shots.js`, `signin-shots.js`.
  Two flakes fixed on the way: cmd/guardian tests with their own keyring clear signing keys first
  (`resetForOwnKeyring`: keys survive `testutil.Reset`, other packages leave some under another "k1"); the
  e2e log check exempts "back-channel logout failed after retries" (the app's URI, not a person's address).
- **S3 backups + login_hint/prompt=create (2026-12-05):** `internal/s3` (own SigV4 client: sign.go with
  VerifySignature; s3.go Put/Head/Get/List/Delete; ConfigFromEnv BACKUP_S3_*), `internal/s3/s3test` fake store
  checking signatures/MD5/sha256. Signer verified vs AWS GET example (f0e8bd…) and minio-go signer (harness
  outside repo). CLI `backup --s3 --keep`, `backup list|download --s3`, `restore --from-s3 latest
  --apply-deletions s3` (cmd/guardian/backup_s3.go). `BackupOptions.Destination/Stored` → audit `destination`;
  metric labelled `destination` (`store.LastBackupTimes`). Chart: `backup.recipients/includeAudit/resources`,
  `backup.local{enabled,schedule,keep,persistence}`, `backup.s3[]` → `templates/_backup.tpl`
  guardian.backupCronJob, one CronJob per target (`<fullname>-backup[-name]`); an s3 entry's `enabled: false`
  (default true, read with `dig`) sets `suspend: true`. M11 login_hint
  (`req.LoginHint`, `/login?hint=`), M12 prompt=create (→ /signup), both via `continueAs` page
  `continueas.html` (S8b) when signed in.
  - Backup PVC is a pre-install/pre-upgrade hook rendered only while lookup finds none (helm --wait waited
    forever on a WaitForFirstConsumer claim: the CI upgrade step timed out).
- **Request contexts (2026-12-14, P16).** Every store function takes `ctx context.Context` first and reaches
  Postgres only through `pool(ctx)` (Exec/Query/QueryRow/Begin) or a `*txn` from `pool(ctx).Begin()`
  (`store/pool.go`). Reads (SQL without INSERT/UPDATE/DELETE/TRUNCATE/MERGE) run under ctx and stop when it
  is cancelled; writes, locking reads and every transaction run under `context.WithoutCancel(ctx)`. Helpers
  that take a `*txn` need no ctx (it carries one). `httpx.FinishChanges` (public router) detaches POST,
  PUT, PATCH and DELETE requests from the client, so a change and its follow-up always finish; `account.Notify`
  detaches too. Handlers pass `r.Context()`, jobs their own ctx, tests `t.Context()` (`browser` methods use
  `b.t.Context()`), `main` and the metrics collectors `context.Background()`. **New store functions: ctx
  first, `pool(ctx)`, never `GetDatabaseConnection()` (tests and testutil excepted).** Tests:
  `store/cancel_db_test.go`, `TestFinishChangesKeepsChangesRunning`, `e2e/hangup_test.go`.
- **Second review (2026-12-14).** Abandoned reads: `httpx.Abandoned(r)` (request ctx done); `LogProblem`,
  `lookupSession` and similar log sites skip the error log for them (debug only), and `Metrics` records a
  read's 5xx as `statusAbandoned` (499) (`TestAnAbandonedReadIsNotAServerError`). Clean-up:
  `StartMaintenance(ctx)` (idle timeout read from `settings` each run), hourly, each step a named
  `cleanupDelete` in its own transaction with `SET LOCAL statement_timeout` = `cleanupStatementLimit` (5m),
  one `clean-up done` info line with `took` and `removed.<step>` (`store/cleanup_db_test.go`). Consent POST:
  a `GetConsent` error stops the save (it would replace the earlier consent;
  `TestE2EConsentIsNotReplacedWhenTheEarlierOneCannotBeRead`). `account.AskForAccess` reads
  `AccessDeciders` **before** `RequestAccess` (was AskToJoin; replaced the same day by app requests); any
  error → nothing saved. **Pattern: read what a follow-up needs before
  saving, so a failed read can't leave a half-announced change.** ARCHITECTURE has the package map and the
  path of a request.
- **Exports (2026-12-14, owner: "only export what is necessary or intended as a public interface").** 65
  package-level names that no other package used (66 with `tlspolicy.Mode`) became unexported, with a type-checked tool (scratch
  `unexport`: go/types over every package and its tests; a name stays exported when another package or test
  uses it, or when it is in the API of something that stays exported). **Keep it that way: export a name only
  when another package needs it.** Methods and struct fields were not part of it (JSON, templates and
  interfaces need many of them); going through them one by one is for later (owner: no hurry). No CI
  check for exports (owner: not necessary). `tlspolicy.Mode` followed by hand (its variable became `current`).
- **Full review (2026-12-14), patch 1 of 3.** See ROADMAP "Full review". Database timeouts:
  `config.DBTimeouts` (`DB_STATEMENT_TIMEOUT` 15s, `DB_LOCK_TIMEOUT` 5s, `DB_IDLE_IN_TRANSACTION_TIMEOUT` 1m,
  chart `database.timeouts`) set as runtime params in `store.openPool`; `cfg.DB.ForMaintenance()` (lock 30s only)
  for migrations (own pool in `initializeDB`), `guardian migrate` and every CLI `connect`; testutil's advisory-lock
  session sets both to 0. Audit: `store.AuditEvent`/`db.Event(...)`; rights-changing store functions take
  `events ...AuditEvent` and call `writeEvents(tx, events, key, value...)` before commit (A35,
  `store/audit_tx_db_test.go`); `db.Audit` stays for the rest and counts failures
  (`guardian_audit_write_failures_total`). **A new rights change passes its event to the store, not db.Audit.**
  Chart: `guardian.dbConnection` helper, `guardian.spread` (`spreadAcrossNodes`), `extraEnv` refuses chart-set
  names (`TestExtraEnvRefusesWhatTheChartSets`). `httpx.lookupSession` tells a DB error from no session (503).
  `account.ReauthAttemptWindow` (was `ReauthWindow`, clashing with httpx's). Tests: `e2e/route_rights_test.go`
  (handler-checked routes vs outsiders), `cmd/guardian/commands_test.go` (keys, mfa reset, scheduled backup).
  CI: govulncheck job (weekly too), `-shuffle=on`. Patch 2 (done): `internal/account` (see the layout below),
  moved mechanically (declarations with their docs; `auth.SealJSON`/`OpenJSON` replace web's seal/unseal).
  Patch 3 (done): `internal/settings` (see the layout below); `api` no longer imports `web`.
- **Chart values reviewed (2026-12-11, P14).** New layout in install order (see ROADMAP "The chart's values,
  reviewed"): `backend.*` for the backend pods, `proxies.*`, `config.{sessions,accounts,loginLimits,tokens,mail,log}`,
  `database.{name,user,migrationUser}` shared, secrets set where used (SMTP at `config.mail.passwordKey`). Real
  defaults; `internal/config/chart_defaults_test.go` reads values.yaml (a small scalar reader, no YAML library)
  and compares with `Load()` defaults. Schema strict (`additionalProperties: false`, plus `global`); the chart
  checker validates the CI values and refusals with `jsonschema` (draft 7). `SMTP_SECURITY=disabled` (was
  none). Chart README.md. Open (owner): image defaults when published; documentation review before 1.0.
- **Database roles (2026-12-10, P12 and P13), both steps done.** Bundled Postgres: `POSTGRES_USER=postgres`
  (password `postgres-password`), `charts/guardian/files/postgres-init.sh` (ConfigMap `<pg>-config` with
  pg_hba.conf, mounted as `/docker-entrypoint-initdb.d/10-guardian.sh`; Compose mounts the same file) makes
  `guardian` (owns the DB; `db-password`) and `guardian_migrate` (`db-migration-password`, unused yet).
  pg_hba: local/loopback trust, otherwise only those two roles to the Guardian DB (`hostssl`, or `host` with
  TLS disabled). Owner: all passwords forced from the Secret (Argo CD has no `lookup`, so no generating).
  `server.warnIfSuperuser` (`store.IsSuperuser`) logs a warning. `.gitattributes`: `*.sh eol=lf` (the PC
  checks out CRLF). Chart CI checks roles on kind. Step 2: `guardian_migrate` owns the DB; the Deployment's
  init container `migrate` (env `guardian.migrateEnv`: DB_USER = migration user, `DB_MIGRATE_GRANT_TO` =
  Guardian's role) runs `guardian migrate`, then `store.GrantRuntimeRole` grants rows + TRUNCATE + sequences
  + default privileges; backend `DB_MIGRATE=wait`; `kubectl.kubernetes.io/default-container: backend`. The
  Job and `migrations.mode` are gone. Restore truncates without `RESTART IDENTITY` (needs sequence
  ownership). External: `database.external.migrationUser` (same as `user` = one role, no grant). Compose has
  a `migrate` service. Test `TestMigrationsRunAsTheirOwnRoleAndGuardianOnlyUsesRows` makes real roles and a
  database. Owner: later look at automating more of the external setup.
- **The look (2026-12-10, P11):** run time, chart `theme` → `THEME_TITLE`, `THEME_COLORS` (`name=#hex,…`),
  `THEME_BACKGROUND_COLOR`/`_IMAGE`, `THEME_LOGO`, `THEME_FAVICON` (files under `/theme`, `theme.volume`).
  `internal/theme`: `Build` (server start; bad files stop it), `deriveColors` (nine colours + optional link →
  ~25 tokens of both stylesheets and `EmailColors`; a group is written only if a colour it comes from is set,
  so defaults stay exact), background widths + `coverQuery` media queries, logo (mask) and favicon checks,
  `EmailFor` (colours/title without files, for the CLI). Served by `web.SetTheme`: `/static/theme.css`
  (sign-in, linked versioned after guardian.css), `/static/theme-ui.css` and `/static/favicon` (management
  UI links them unversioned → `no-cache`), theme SVGs with a sandbox CSP. Stylesheets use `--page-bg`,
  `--page-image`, `--logo`, `--backdrop` tokens. Title: `web.Title()`, `{{title}}` in templates,
  `site_title` in `/me` → `site.title` (`lib/site.svelte.ts`) in the UI, `mail.SetSite` (name + colours,
  also the TOTP issuer). `MAIL_FROM` is address only. Tests `internal/theme/theme_test.go` (defaults equal the
  stylesheets; every colour token is reached), `e2e/theme_test.go`. Compose: `.env` + `theme.local/`
  (git-ignored). **Owner's background picture (BotW screenshot, Nintendo's) lives in their `theme.local/`, not
  in the repo; never commit it.**
  **Open: remind the owner to try some colours (`THEME_COLORS` in `.env`) to see how well the worked-out
  palette adjusts (asked 2026-12-10).**
- **Role two-factor optional (2026-12-10):** `REQUIRE_ROLE_MFA` / chart `config.accounts.requireTwoFactorForRoles` (default true,
  owner: one setting for admins, owners and app admins; install time only; silent when off). `store.RoleMFA()`
  (`settings.Get().RequireRoleMFA`) false makes `requirementReason` return ""; role routes use `httpx.RequireRoleMFASession`
  (AdminOnly, `delegated` and `listDelegated` in `api/api.go`). `factorGuard` keeps
  `RequireMFASession` on purpose. Tests: `e2e/rolemfa_test.go`, `TestRoleMFAIsOnUnlessTurnedOff`. The dev compose sets
  `REQUIRE_ROLE_MFA: "false"` (owner, 2026-12-10). **Next:
  build-time customization of Guardian's look; the owner wants to discuss it before anything is built.**
- **Post-quantum guidelines (2026-12-09):** compared with NIST IR 8547, EU/ECCG, BSI, ANSSI, Sweden, UK and ASD
  in `docs/CRYPTOGRAPHY.md`. Owner: paired tokens wait for the RFC; bundled Postgres 18 with `ssl_groups` (done:
  chart sets it only for tag >= 18 via `regexFind`/`atoi`, `require` refused below 18, chart CI step "Post-quantum
  key exchange with the bundled Postgres" proves it on kind; compose mounts `/var/lib/postgresql`); pure
  ML-KEM-1024 TLS left until needed; signed releases: plan in ROADMAP "Signed releases", **on hold** (owner: the
  repo is public, but no attestations until closer to the 2030 deadline). Postgres 18 itself was
  not run here (cloud Postgres is 16/OpenSSL 3.0); CI verifies it.
- **Post-quantum (CNSA 2.0):** owner: CNSA 2.0-ready (no strict mode), phases 1+2 in 1.0, ML-DSA-87 only.
  Phase 1 done: `internal/tlspolicy` (TLS_POST_QUANTUM prefer|require; applied in store.openPool via
  pgx.ParseConfig, mail/smtp.go, logout client; main `loadConfig` calls Configure), chart
  `config.postQuantumTLS` (fails with bundled PG < 18 + require), age1pq backup test, docs/CRYPTOGRAPHY.md.
  Phase 2 done: Go 1.27 (go.mod, Dockerfile); `auth/mldsa.go` (jwt method `ML-DSA-87`, sign without
  context), keys.go AKP JWK (`pub`), PKCS #8 storage (Go 1.27 x509 supports ML-DSA), `db.SigningAlgs`
  RS256, ES256, ML-DSA-87; schema CHECKs; e2e `TestE2EPostQuantumTokens` (tokens ~6.6-6.7 KB). Facts checked 2026-12-03: RFC 9964 (ML-DSA JOSE: alg `ML-DSA-44/65/87`, kty `AKP`, priv = 32-byte
  seed, ctx empty); `draft-ietf-jose-pq-composite-sigs-06` (e.g. `ML-DSA-87-ES384`); Go 1.26 has mldsa only in
  `crypto/internal/fips140`, public `crypto/mldsa` from Go 1.27; Go 1.26 TLS offers X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024 by default; vendored age v1.3.2 parses `age1pq1` (ML-KEM-768+X25519).
- **Logs:** `e2e/logs_test.go` fails the e2e run when the server logs an email or IP address. Keep logs to
  ids and fixed words.
- **Metrics rule:** labels only from fixed sets (outcome, method, reason, route pattern, app *name*; unknown
  client ids become `unknown`). Never usernames, ids, IPs, user agents or raw request values;
  `TestE2EMetricsCountHowNotWho` checks it. Gauges read from the database live in `httpx/metrics.go`
  (`stateCollector`, cached `StateMetricsMaxAge` = 30 s, 0 in e2e; queries in `store/metrics.go`) and say
  "use max(), not sum()" in their help. Counters pre-create every fixed label pair. Sessions and per-app
  sessions are separate metrics on purpose (owner: avoid misuse in Grafana). Each new metric goes in METRICS.md.
- **0.6 built** (2026-11-21): every done requirement in USERS.md names a test via `// Covers: X, Y`
  in the test's doc comment; `backend/requirements_test.go` (package `guardian_test` at the module root) fails on
  gaps and unknown ids and generates the table between the markers in TESTING.md
  (`UPDATE_REQUIREMENTS=1 go test -run TestEveryDoneRequirementHasATest .`). **When adding a requirement or a
  test, add `Covers:`.** Route permissions: `internal/api/permissions_test.go` (lists `openRoutes`, `userRoutes`;
  everything else must be AdminOnly) and `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt`. e2e `TestMain` calls
  `auth.UseCheapHashesInTests()`. Full suite ~30 s with `-race`. Runbook for a locked-out admin in INSTALL.md,
  run by `internal/store/runbook_db_test.go`. `RemoveAllTOTP` keeps keys and the codes of accounts with a key.
  Local Postgres data now in `/var/lib/postgresql/guardian/data` (the scratch folder's permissions can change
  under a running Postgres and crash it).
- **0.5 built** (committed `af5fb2d`; the real cluster install waits for the cluster), in four parts (`docs/ROADMAP.md`): (1) audit retention and single-app group clean-up,
  (2) security keys and passkeys (`github.com/go-webauthn/webauthn` v0.18.2, vendored 2026-11-20), (3) release
  workflow and SonarQube, (4) the cluster parts. Then 0.6: a review of the tests, and every requirement
  implemented with at least one test (owner's request, 2026-11-20).
  - **Passkeys (decided 2026-11-20):** a passkey signs in on its own, with no further step, and counts as
    two-factor (apps with `require_mfa` and administrators' rights accept it).
  - **Part 4, the full chart (locally, no cluster yet): committed (`af5fb2d`).** Frontend image `frontend/Dockerfile`
    (nginx-unprivileged 1.27, `frontend/nginx/default.conf` + `headers.conf`, probe `/_ui/health`, read-only with
    `/tmp` emptyDir). Chart: `templates/frontend/*`, routing split in `httproute.yaml`/`ingress.yaml`,
    `backend/hpa.yaml`, `backend/servicemonitor.yaml` (internal Service labelled `guardian.dev/service: internal`),
    `networkpolicy.yaml` (pods that may reach the bundled Postgres carry `guardian.dev/database-client`),
    `jobs/migrate.yaml` (hook; `fail`s unless `database.mode: external`; env from `guardian.commandEnv`, not the
    ConfigMap), `jobs/backup.yaml` (CronJob + PVC with `helm.sh/resource-policy: keep`), mail and other settings
    in the ConfigMap. Backend: `DB_MIGRATE=startup|wait` (`config.Database.Migrate`; `guardian migrate` always
    migrates), `guardian backup --out-dir DIR --keep N` (`pruneBackups`). Compose: `--profile ui` builds the
    frontend image and puts `docker/gateway.conf` (nginx) on :3008 routing like the chart. CI: chart.yml `install`
    job on kind (bundled + UI, upgrade + backup by hand, S3 backups to an in-cluster single-node Garage
    `dxflrs/garage` read back from the runner with the image (list, download, verify with a CI-only age
    identity; keep 1 prunes; a paused store's CronJob is suspended; passed in CI 2026-12-06), second release with the Job against external Postgres);
    frontend.yml builds the image; release.yml publishes both images. **No helm here:** `helm`, `kind` and
    image registries are blocked in the cloud container (Docker runs but cannot pull). Check the chart with the
    stand-in renderer `scratchpad/minihelm` (Go text/template + the few Sprig functions the chart uses;
    `check.py` renders every `ci/` file and asserts routing, Job, CronJob, policies) and the schema with
    `jsonschema`; the real `helm` runs in CI. SonarQube paused by the owner (2026-11-20).
  - **Part 3, release workflow, SonarQube, Generate: committed (`af5fb2d`).** `.github/workflows/release.yml` (tag
    `vX.Y.Z` → checks via `workflow_call` of backend/frontend/chart workflows → `ghcr.io/krysset/guardian-backend`
    amd64+arm64, chart `oci://ghcr.io/krysset/charts/guardian`, GitHub release). Dockerfile cross-compiles
    (`--platform=$BUILDPLATFORM`) and takes `VERSION`; `server.Version` via ldflags, `guardian version`,
    `guardian_build_info`. SonarQube: `docker compose --profile sonarqube` (oauth2-proxy v7.15.5 on :3006 in
    front of SonarQube 26.11 community, HTTP header sign-in; SonarQube has no port of its own),
    `docs/LOCAL-SONARQUBE.md`, proxy pattern in INTEGRATION.md. The owner runs it and fills in the measured
    staleness. Frontend: `lib/password.ts` (`generatePassword`, `copyText`), `PasswordField` has a bindable
    `show`. Passkey-only accounts are a 1.x candidate (owner, 2026-11-20).
  - **Part 2, security keys and passkeys: committed (`b123232`, with part 1).** `internal/passkey` (relying party = issuer host,
    origins = issuer + `ALLOWED_ORIGINS`; ceremonies sealed in tokens with kind and account; `used_challenge`
    makes each answer count once; clone warning refused). `store/webauthn.go` (`account_mfa` type `webauthn`
    with `credential_id` + `credential` JSONB; `RemoveFactor` keeps the last method when required and drops
    the codes with the last one). Web: `/login/passkey`, `/mfa?key` (S14), `/mfa/setup?method=key`; the pages
    post forms, `guardian.js` runs the dialogs (`data-webauthn` = create, get, passkey). amr: passkey
    `hwk,user`, password+key `pwd,hwk`; `httpx.TwoFactor(amr)` replaces checks for "otp". API: `/me/mfa/keys`,
    `/me/mfa/keys/finish`, `PATCH|DELETE /me/mfa/keys/{key}`, `/me/mfa/finish` (was `/me/mfa/totp/finish`),
    `/me/reauth/key` + `key` in `POST /me/reauth`. Tests: `testutil.Authenticator` (software key, own CBOR),
    `e2e/passkey_test.go`; browser check `scratchpad/ui04/passkeys.js` uses Chromium's CDP virtual
    authenticator (it answers conditional mediation at once, so the script turns suggestions off for the
    button and S14 paths). **Schema changed** (`credential` column, `used_challenge`): recreate local databases.
  - **Part 1, retention: committed (`b123232`).** `AUDIT_RETENTION` (config `AuditRetention`, `store.AuditRetention`,
    chart `config.auditRetention`); `store.PruneAudit` (batches of 5000) and `RemoveOrphanedSingleAppGroups`
    run in the hourly `cleanup`. `GET /overview` has `audit_retention_days`.
- Go modules cannot be fetched in the cloud: `proxy.golang.org` is refused by the agent proxy (npm works with
  `NO_PROXY=` cleared). New modules always come from the owner's `go mod vendor`.
- **0.4 built** (committed `d0e64af`; the nginx image and the chart's frontend wait for the cluster), in five parts (`docs/ROADMAP.md`): (1) foundation, (2) Home and the account area,
  (3) admin accounts and overview, with a two-factor step-up for the management UI (a session without
  two-factor gets `/mfa` with `return_to` instead of "sign out and in again"; decided 2026-11-20), (4) admin groups and apps, (5) audit log, a browser pass, docs.
  - **Part 5, audit log and the browser pass: committed (`d0e64af`).** `/admin/audit` (AD11): filters in the address
    (`event`, `username`, `app`, `cursor`), 50 a page, Previous via a stack of cursors, a row opens its details
    (links to the account, app and group, the raw metadata). On a phone the rows become stacked cards. API:
    AuditEntry gains `target_username`, `app_name`, `group_name` (joined through `uuidOrNull`, so metadata that
    is not an id never breaks the query); `?username=` resolves an account (also one in its grace period) to
    `about`, 404 `account_not_found` if none. `lib/events.ts`: `eventWords(type, metadata)` (says "App
    disabled" etc.), `summary(entry)`, `who(entry)`, `eventGroups` for the filter. `[...rest]` is gone; unknown
    admin paths get the 404 page. Browser pass: `scratchpad/ui04/part5.js` (every page at 1280 and 390 wide).
  - **Part 4, admin groups and apps: committed (`5dcebd6`).** Pages `/admin/groups` (AD4), `/admin/groups/new`
    (AD6), `/admin/groups/[group]` (AD5), `/admin/apps` (AD7), `/admin/apps/new` (AD9), `/admin/apps/[app]`
    (AD8, with AD10). Components: `CopyField`, `UriList` (https, localhost or a custom scheme, no fragment;
    `required` keeps the last one), `SecretDialog` (AD10), `GroupMembers` (shared by AC6 and AD5; `search`
    turns on suggestions for admins only), `AppSettings`, `AccessFields`. API: `GET /scopes`
    (`store.ListScopes`), audit filter `app` (actor app or metadata `app`). `POST /apps` answers
    `{app, client_secret}`. `/admin/[...rest]` still stands in for `/admin/audit` until part 5.
    Browser check: `scratchpad/ui04/part4.js` (session-local).
  - **Part 3, admin overview and accounts: committed (`e207a35`).** Pages `/admin` (AD13), `/admin/accounts`
    (AD1), `/admin/accounts/new` (AD3), `/admin/accounts/[account]` (AD2), `/admin/deleted` (AD12); the admin
    layout loads `/overview` once (`depends('guardian:overview')`) for the start page and the A23 warning.
    API: `api/overview.go` (`GET /overview`, `DELETE /accounts/{account}/sessions`), `store/overview.go`,
    `CountAccounts`, audit `about` (actor, or metadata `account`/`target`) with `actor_username`,
    `deleted_by_username`, AccountDetail `is_admin` and `mfa`. Web: `GET /mfa/stepup` in `web/mfa.go`. The API
    client sends `403 mfa_required` there. `askConfirm` takes `typeToConfirm`. `lib/events.ts` words audit
    events; `lib/locales.ts` has the language and time zone choices. e2e: `e2e/admin_area_test.go`.
    Load files may only export `load` and Kit's options; other exports need a `_` prefix (`_pageSize`).
  - **Part 2, Home and the account area: committed (`e3aee9c`).** Pages `/` (H0), `/account` (AC1),
    `/account/security|sessions|apps|groups|data`, `/account/groups/[group]` (AC6). API: `api/me.go` (home,
    sessions, connected apps, groups, email removal and cancel, add a member by login) on `store/me.go`;
    `api/useragent.go` ("Firefox on Windows"). e2e: `e2e/account_area_test.go`.
  - **Part 1, foundation: committed (`b836b22`).** See "Management UI" below.
- **0.3 is built**, in six parts (`docs/ROADMAP.md`): (1) email, (2) re-authentication, (3) two-factor,
  (4) account deletion and the deletion log, (5) signing keys and the keyring, (6) abuse protection.
  - **Part 1, email: committed (`17f8ad0`).** See "Email" below.
  - **Part 6, abuse protection: committed (`20fd053`).** `web/login.go`: the account is looked up first;
    failures count under `login:account:<id or lowercased login>:ip:<ip>` (5 per 15 minutes) and `login:ip:<ip>`
    (50); a refusal runs `auth.DummyVerify`. The numbers are `config.LoginLimits` (`LOGIN_FAILURE_WINDOW`,
    `LOGIN_MAX_FAILURES_PER_ACCOUNT_IP`, `LOGIN_MAX_FAILURES_PER_IP`; chart `config.loginLimits`), read from
    `settings.Get().LoginLimits` (`config.Defaults()` holds the defaults). `honeypotHit(r, form)` in `web/signup.go` (audit `honeypot`, metric
    label `honeypot`), used by sign-up and `/forgot`. e2e: `TRUSTED_PROXY_HOPS=1`, and `browser.ip` is sent as
    `X-Forwarded-For` to act from another address.
  - **Part 5, keys: committed (`c453ea7`).** `auth/crypto.go` is the keyring (`ParseKeyring`, `SetKeyring`,
    `Encrypt`/`Decrypt` with `AAD(table, column, row)`, `Seal`/`Open` for browser-held tokens). `auth/keys.go`:
    `Keys` reloads (`Reload`, `ActiveKID`). `auth/maintenance.go`: `MaintainKeys` (reread the keyring file,
    `db.AdvanceSigningKeys`, reload keys, `Reencrypt`, metric) every minute. `store/signingkeys.go`: the stages
    and `EmergencyRotate`; `store/keyring.go`: the encrypted values. `cmd/guardian/keys.go`: `keys list|rotate|
    reencrypt`, `mfa reset-totp --all`. `server.UseKeyring(cfg)`. Config: `KEY_ENCRYPTION_KEYS_FILE` or
    `KEY_ENCRYPTION_KEYS`, `SIGNING_KEY_LIFETIME`. Backups: `Manifest.KeyringKeys` ("id:fingerprint").
    Schema changed (signing_key stages). Tests set keyrings with `auth.SetEncryptionKey` (one key "k1").
  - **Part 4, account deletion: committed (`131cc81`).** `store/deletion.go` (`SoftDeleteAccount(id, by)` sets
    `deleted_by`, `erase_after`, `held_memberships`; `RestoreAccount`; `EraseAccount`/`EraseAccountTx` delete the
    row, scrub the audit entries (`personalKeys`, IP) and log the id in `deletion_log`; `EraseDueAccounts` runs in
    maintenance; `ExportAccountData`). `api/deletion.go`: `DELETE /me`, `GET /me/export`, `GET /accounts/deleted`,
    `POST /accounts/{id}/restore`, `POST /accounts/{id}/erase`. `backup/deletions.go`: the deletion log file
    (`GUARDIAN-DELETIONS 1` + JSON lines), `guardian deletions export`, `restore --apply-deletions`. Config
    `DELETION_GRACE_PERIOD` (720h). Schema changed again (account columns, `deletion_log`).
  - **Part 3, two-factor: committed (`9d95287`).** See "Two-factor" below. `rsc.io/qr` vendored 2026-11-20.
  - **Part 2, re-authentication: committed.** `httpx.RequireReauth(w, r)` in a handler answers
    `403 reauth_required` unless the session's `auth_time` is under 5 minutes old (`httpx.ReauthWindow`);
    `Authenticate` puts `auth_time` in the context. `POST /api/v1/me/reauth` (`api/account.go`) checks the
    password (5 failures per 15 minutes per account) and moves `auth_time` (`db.Reauthenticate`). Protected
    today: username (`PATCH /me` only when `username` is in the body), email, password. **Every new protected
    change (two-factor, recovery codes, sessions, connected apps, deletion) must call `RequireReauth`.**
- Tests: 400 (2026-12-17), all passing with `-race -shuffle=on` (`docs/TESTING.md`).

## Repository map
- `backend/` — Go module `guardian` (Go 1.27): chi, pgx, goose, golang-jwt, prometheus.
  - `cmd/guardian/main.go` — entry point (`serve`, `migrate`): loads `.env` if present, validates the
    configuration, sets up logging, runs the server. `backup.go` — `backup`, `backup verify`, `backup decrypt`
    and `restore`: data on stdout, everything else (logs too) on stderr; `verify` and `decrypt` need no
    configuration. `apps.go` — `apps create` (register an app from a file). `cli.go` — what the runbook
    commands share (dry runs, `--reason`, audit).
  - `sampleapp/` + `cmd/sampleapp/` — the sample app (see the 2026-12-07 note); nothing of Guardian's.
  - `internal/backup/` — the backup file (`format.go`: magic line, manifest in the clear, age payload of
    gzipped JSON rows, size and SHA-256 trailer), `database.go` (the table list in restore order, the tables
    left out, snapshot dump, restore into a fresh database with `json_populate_recordset`), `commands.go` (dry
    runs, the destructive-command rules, audit entries). A new table must go into `tables` or `notBackedUp`;
    `TestEveryTableIsBackedUpOrLeftOutOnPurpose` fails otherwise.
  - `internal/config/` — every environment variable in one place, validated at startup; all problems reported
    at once. `backend/.env.example` lists them.
  - `internal/server/` — wiring: database, keys, the two routers, both listeners, clean shutdown.
    `server.Configure(cfg, keys)` sets the settings snapshot (`settings.Set`) and builds the passkey relying
    party and the signing keys; the e2e tests call it too.
  - `internal/settings/` — the configuration as one read-only snapshot (2026-12-14, review patch 3):
    `settings.Set(cfg)` once at startup (server, and the CLI's `loadConfig`), `settings.Get()` wherever a value
    is needed, `settings.Title()`. Until set it holds `config.Defaults()`. **No package keeps its own copy of a
    setting; tests change one with `testutil.Settings(t, func(c *config.Config){...})`** (httpx's own tests
    have `withSettings`). Built state stays with its package: `mail.Configure(sender)` + `mail.SetSite`,
    `passkey.Configure`, `tlspolicy.Configure`, keys, `web.SetTheme`. `httpx.Issuer()` is a function now.
    - Public `:3001`: Home, sign-in pages, OIDC, `/api/v1`, `/static/`. Unknown paths get the HTML 404 page.
    - Internal `:3002`: `/metrics`, `/healthz`, `/readyz`.
  - HTTP packages; dependencies point one way: `httpx` <- `account` <- `web` <- `oidc` <- `api`, and `api`
    uses `account` directly (since 2026-12-14 it does not import `web`); everything reads `settings`;
    `internalapi` uses only `httpx`.
    - `internal/account/` — the account rules the sign-in pages and the API share (2026-12-14, review): names
      and passwords and sign-up (`account.go`), the second factor and its setup (`secondfactor.go`), confirming
      it's you (`reauth.go`), confirmation emails (`email.go`), requests for access (`requests.go`), notifications and
      summaries (`notifications.go`), `ScopeLines`. Renders nothing; `doc.go` says what belongs there. **A rule
      both web and api need goes here, never in web.**
    - `internal/httpx/` — settings (`Issuer`, session timeouts, cookie names), JSON responses and errors
      (`Fail`, `LogProblem`, `Recover`, `Trace`, `DecodeJSON`), `ClientIP`, `SafeReturnTo` (only `/authorize?...`),
      `ValidRedirectURI`, session cookie and CSRF helpers, `Authenticate`, `AdminOnly`, `RequireSameOrigin`,
      request metrics, `RateLimited`.
    - `internal/web/` — Home and the sign-in pages, as pages (see "Sign-in pages" below); `oidc` renders its
      consent and logout pages through it.
    - `internal/oidc/` — `oidc.go` (discovery, JWKS), `authorize.go` (authorize, consent, no-access, the
      temporary-password check), `token.go` (`/token`, `issueTokens` — the one place that decides whether a user
      may have tokens — `/revoke`), `userinfo.go`, `client.go` (client_credentials), `logout.go` (RP-initiated
      logout with `return_to` for "switch account", back-channel logout).
    - `internal/api/` — `/api/v1`, described in `docs/openapi.yaml`; `TestOpenAPIDescribesEveryRoute` fails when
      they drift apart. `account.go`, `groups.go`, `app.go`, `audit.go`, `machine.go` (`/apps/self`).
    - `internal/internalapi/` — `/metrics`, `/healthz`, `/readyz`.
  - `internal/auth/` — argon2id, the encryption keyring, signing keys (RS256 and ES256, one active per algorithm, `db.SigningAlgs`) and their schedule, JWKS, TOTP. `Keys.Sign(alg, ...)` takes the app's `signing_alg`.
  - `internal/store/` — queries (imported as `db`); goose migrations at startup.
  - `internal/fault/` — the error catalogue (`catalogue.go`); `internal/trace/` — trace ids for logs and answers.
  - `migrations/00001_init.sql` — the whole data model, embedded. Edited in place until 1.0; it records a
    fingerprint of itself and Guardian refuses a database made by another revision, so **after any edit, existing
    development databases must be recreated (`docker compose down -v`); tell the owner.** Columns for later
    features (require-MFA flag, key stages, keyring tags, deletion log) are added with their feature, not before.
  - `internal/testutil/` (helpers for database tests), `e2e/` (HTTP tests against both routers).
- `charts/guardian/` — the Helm chart (0.2): backend Deployment, Services, PDB, bundled Postgres, HTTPRoute,
  Ingress; `ci/*.yaml` are the values CI renders. `docs/INSTALL.md` explains it.
- `frontend/` — the management UI (0.4): SvelteKit 3 (config lives in `vite.config.ts`; there is no
  `svelte.config.js`), Svelte 5 runes, Vite 8, TypeScript 6, `adapter-static` with the fallback `200.html`.
  See "Management UI" below.
- `docker-compose.yml` — backend, Postgres 18, Mailpit, the sample app (registered by `sampleapp-register`),
  and Grafana and SonarQube behind profiles.
- `.github/workflows/backend.yml` — format check, vet, tests against Postgres, image build;
  `chart.yml` — helm lint, helm template and kubeconform for every `charts/guardian/ci/*.yaml`.
- `docs/` — see `README.md` for the list.

## Data model (`00001_init.sql`)
- `account` — the OIDC subject; profile columns map to standard claims. `email` is always confirmed or NULL.
  `must_change_password` is set by admin-set passwords and on the seeded admin. Soft delete via `deleted_at`.
- `app` — an OIDC client: public or confidential, redirect URIs, PKCE, first-party (skips consent), token
  lifetime, `refresh_mode` (`stable` or `none`), `access_rule` (`groups` or `anyone`), homepage. `app_secret`
  holds several secrets, so rotation can overlap.
- `scope`, `app_scope`, `account_consent`; `app_user` (accounts that have signed in to an app).
- **Groups:** `user_group` (immutable `key`, editable `display_name`, `is_system`, optional `owner_group_id`;
  single-app groups have `bound_at`, `bound_app_id` and, once the app is deleted, `bound_app_deleted_at`),
  `group_member` (optional `expires_at`), `app_group` (which groups an app is told about).
- `session` (SSO; idle and absolute timeouts), `authorization_code`, `refresh_token` (one row per
  sign-in and app: a stable token's hash, or a rotating sign-in's sealed key and seq), `session_app` (for back-channel logout), `signing_key`.
  Access tokens are not stored.
- `account_token`, `account_mfa` — for 0.3, unused so far. `rate_limit` (UNLOGGED), `audit_log` (append-only).
- Seed: standard scopes; the group `guardian-admins`; an `admin` account in it, whose password comes from
  `ADMIN_INITIAL_PASSWORD` (or is generated and logged once) and must be changed at its first sign-in.
- The last-administrator rule lives in the store: one active account always stays in `guardian-admins` through a
  membership without expiry.

## Sign-in pages and Home (`internal/web`)
- `templates/*.html`: `layout.html` plus one file per page (each defines `content`, optionally `bar`).
  `static/`: `guardian.css`, `guardian.js`, `background.jpg`, `logo-mask.svg`, `favicon.svg`. All embedded and
  served from `/static/<name>?v=<content hash>`, cached for a year.
- `templates.go`: `Render`, `Page`, `Error(w, kind)` for the error pages, `ScopeLines` (consent wording),
  `Configure` (the optional `HELP_URL` and `PRIVACY_URL` footer links). `login.go`, `signup.go`, `password.go`
  (the forced new password after a temporary one), `home.go`, `account.go` (username and password rules and
  `CreateAccount`; the API sign-up was removed in O5, e2e signs up with `signUp(t, name, pw)` through the form).
- **No inline styles or scripts:** the CSP is `default-src 'none'; style-src 'self'; script-src 'self'`, enforced
  by `TestPagesHaveNoInlineStylesOrScripts`. A side effect: `fetch` from the browser console fails on these pages
  (use a JSON page such as `/api/v1/me`).
- `guardian.js` adds the password show buttons and centres the bar's content vertically, moving the logo
  cut-out with it (`--logo-y`). Without JavaScript the content sits at the top. The consent page is not centred.
- **Dark only.** The favicon is the head logo, black on light browser tabs and white on dark ones. The owner's
  logo files: "dark" means a black icon, "light" a white one; full, mid and head variants.
- Error notices shake once per page load (not with reduced motion).
- Parts of later releases (security key, "go to your account") stay out until they work. The email field,
  "Forgot password?" and `/forgot` appear only when email is configured (`mail` template function). `/` is a simple Home (connected and available apps) until the management UI's Home in 0.4.
- The background image is the 640×360 one from the design board; a full-size one would look sharper.

## Email (0.3 part 1)
- `internal/mail`: `SMTP` sender (starttls, tls or disabled), `Compose` (multipart text and HTML, quoted-printable),
  an in-memory background queue with retries (`Enqueue`; lost on restart, by decision), `Capture` for tests.
  The emails (E1 confirm, E2 reset, E3 password changed, E5 email changing) render from one `email` value
  through `templates/email.html` and `email.txt`; inline styles, light colours. Times in the account's
  `zoneinfo` (`time/tzdata` is in the binary). `mail.mask` hides addresses (`a•••@example.com`).
- Config: `SMTP_HOST` (empty = email off), `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_SECURITY`,
  `MAIL_FROM` (its name is the site name in emails), `REQUIRE_EMAIL`. Compose sends to Mailpit (port 3003 UI).
- `internal/web/email.go`: S2b `/signup/inbox` (resend, change address), S12 `/confirm`, S10 `/forgot`, S11
  `/reset`. Links are `account_token` rows (hash only; `store/tokens.go`); a new link replaces the account's
  unused ones of the same purpose; 5 links per account per hour. Sign-up with an address creates a `pending`
  account plus a `guardian_signup` cookie whose hash is in the token: the link signs in only in that browser.
  Pending accounts go after 48 hours (maintenance). `ConfirmEmail` gives the address to the first account that
  confirms it (`ErrEmailTaken` for the rest). `ResetPassword` ends every session.
- `PUT /api/v1/me/email` sends E1 to the new address and E5 to the old one; it needs re-authentication (part 2
  added it). Password changes send E3 (S3, `PUT /me/password`, reset).
- The cloud workspace tests real SMTP against a tiny Python sink (scratchpad `mailsink/sink.py`, port 2525).

## Two-factor (0.3 part 3)
- `auth/totp.go`: TOTP (RFC 6238, SHA-1, 6 digits, 30 s, one step of drift), recovery codes (`xxxx-xxxx`,
  alphabet without i l o u, hashed with the account id). `auth.Seal`/`Open` encrypt with the key encryption key.
- `store/mfa.go`: `account_mfa` rows: one `totp` (sealed secret; `sign_count` = last used time step, so a code
  works once) and `recovery_code` rows (hash; deleted when used). `MFARequirement` (admins, owners).
  `StepUpSession` adds `otp` to the session's `amr`. Schema: `app.require_mfa`, a unique TOTP per account.
- `web/mfa.go`: after the password, `mfaAfterPassword` decides: the code (S13 `/mfa`), the required setup
  (S15/S16 `/mfa/setup`), or straight in. The waiting state is the sealed `guardian_mfa` cookie (`mfaFlow`;
  `signin` or `stepup`). `StepUp` is used by `/authorize` for apps with `require_mfa`. The setup logic
  (`NewTOTPSetup`, `ConfirmTOTPSetup`, `FinishTOTPSetup`, recovery-code renewal) is shared with the API; its
  state is a sealed setup token. 5 wrong codes per 15 minutes per account.
- `api/mfa.go`: `/me/mfa/totp` (+ `/confirm`, `/finish`, DELETE), `/me/mfa/recovery-codes` (+ `/finish`),
  `/accounts/{id}/mfa/reset`. `httpx.RequireMFASession` in `AdminOnly` and `groupAccess`.
- Tests: `testutil.AdminAccount` gets an authenticator app (`EnableTOTP`); `testutil.TOTPCode` gives a current
  code and forgets used steps; e2e `mustLoginWith` passes `/mfa` and sets up on `/mfa/setup` by itself;
  `testutil.Session` makes `pwd otp` sessions. Sealed tokens in HTML are entity-escaped (`&#43;`): unescape.
- **Schema changed** (fingerprint differs): the owner's local database must be recreated.

## Management UI (`frontend/`, 0.4)
- **Run it:** the backend on :3001 (docker compose), then `npm install` and `npm run dev` in `frontend/`, and open
  http://localhost:3000. Vite serves `/account`, `/admin` and its own paths, and forwards everything else (sign-in
  pages, `/api`, `/static`, OIDC) to the backend (`GUARDIAN_BACKEND`, default http://localhost:3001), so one origin
  and one session cookie. The backend needs `ALLOWED_ORIGINS=http://localhost:3000` (set in compose).
- **Checks:** `npm run check` (svelte-check, types) and `npm run build`. After changing `docs/openapi.yaml`, run
  `npm run api` to regenerate `src/lib/api/schema.d.ts` (committed).
- **SvelteKit 3, not 2:** imports use `#lib/...` with file extensions (`#lib/api/client.ts`), page state comes
  from `$app/state` (`page`, not `$page`), `refreshAll` replaced `invalidateAll`.
- **Single-page app:** `ssr = false` in the root layout; the root load fetches `/me` for every page. The CSP is a
  `<meta>` tag with the hash of Kit's start script (`csp` in `vite.config.ts`); no inline styles.
- **Files:** `src/lib/api/client.ts` (typed `api.get('/me')` etc.; 401 goes to `/login?return_to=`;
  `403 reauth_required` opens AC8 and retries once; failures are `ApiError` with the API's code; `loadFailed(e)`
  in load functions), `src/lib/reauth.svelte.ts` + `components/ReauthDialog.svelte` (AC8, a native `<dialog>`),
  `components/Frame.svelte` (F2: top bar, area switch for admins, side nav, `banner` slot for A23),
  `components/Icon.svelte`, `styles/app.css` (design F's dark tokens and shared classes), `routes/+error.svelte`
  (404, 403, `mfa_required`).
- **Shared with the sign-in pages:** the font (Figtree, `figtree-latin*.woff2`, OFL in `figtree-OFL.txt`), the
  background and the logo are the backend's `/static/` files; the UI links to them, it does not copy them.
- **Shared parts (part 2):** `confirm.svelte.ts` + `ConfirmDialog.svelte` (`askConfirm({title, message, confirm,
  danger})` before anything that cannot be undone), `format.ts` (dates, `maskIP`, `maskEmail`, `endOfDay` for date
  inputs, `messageOf`), `AppLogo.svelte`, `PasswordField.svelte`, `RecoveryCodes.svelte` (S16's codes: copy,
  download, type one back). Global classes in `app.css` include `.visually-hidden` and `.scroll` (positioned, so
  hidden table headers stay inside it).
- **Home is `/` in the UI** (the dev proxy keeps exactly `/` with Vite). The backend's `/` Home stays as the
  fallback until the chart routes `/` to the frontend.
- Sign-in returns to the UI: `httpx.SafeReturnTo` accepts `/account...` and `/admin...` paths (printable ASCII,
  no `//`, `..`, backslash or `#`) besides `/authorize?`.
- Screenshots: take full-page ones only after `scrollTo(0, 0)`. Taken while scrolled, they draw the sticky top bar
  in the middle of the page and cut off the fixed background, which looks like a bug but is not. Check sticky
  parts with viewport screenshots at several scroll positions.
- Browser check: the Playwright flow signs in through :3000 (two-factor setup with a computed TOTP code,
  password change), edits the profile, ages `session.auth_time` in the database to trigger AC8, and checks a
  phone width.

## Design board
- https://claude.ai/artifact/V4Qwf5xMJg2fWKAGQm3QKJ ("Guardian page designs"). It holds every page in
  `docs/PAGES.md`: the sign-in pages (S1–S16, settled; S1 and S4 are the reference), the emails E1–E6, and Home,
  the account area and the admin area in **design F** (settled for now). Earlier directions (A, B, D, E) are in
  an archive section at the bottom. Dashed tags (0.3, 0.5, 1.x) mark parts of later releases, for review only.
- AD11 tries a full-width glass plate behind the page title; the owner has not decided on it yet.
- Colours: the sign-in blue is the main highlight (`#4fd1e0` on dark), Sheikah orange (`#ff9a3c` on dark) the
  secondary one. Font: Figtree (not bundled yet; the system font is the fallback).
- The board's page files were generated by a script that is not in the repo; edit the board files directly.

## Users, pages and personal data
- `docs/USERS.md`: roles and every requirement with a stable id (V1, U12, O3, A18, P2, M1). Never renumber ids;
  add new ones. `docs/PAGES.md`: every page (S, H, AC, AD, E) with its requirements, and the reverse table. Keep
  both directions in step.
- Personal data only where someone went to see it: Home and the admin overview show none; the account area opens
  on the profile, where the email is masked until shown; session IPs are masked too.

## Working conventions
- Never let staleness exceed the app's `access_token_ttl_seconds`; every refresh re-checks session, account,
  app and groups (`issueTokens`).
- No feature may depend on the number of backend replicas, or on which cluster a replica runs in.
- Secrets and tokens are stored only as hashes or encrypted values. Never log query strings on OIDC routes; logs
  hold account ids at most.
- `docs/openapi.yaml` changes with every API change; `docs/ARCHITECTURE.md`'s mermaid diagrams (they render with
  `mmdc`) change with the design.
- Check visual changes in a real browser (Playwright in the cloud workspace) before handing them over.

## Agreed chart layout (0.2 onwards)
```
charts/guardian/
├── Chart.yaml                 # version = chart semver, appVersion = image tag for both images
├── values.yaml
├── values.schema.json         # fails early on missing host, DB, or secret
├── ci/                        # chart-testing values: default, ha, external-db
├── templates/
│   ├── _helpers.tpl, NOTES.txt, serviceaccount.yaml, configmap.yaml
│   ├── ingress.yaml           # optional standard Ingress; one host, path routing (/account, /admin, /_app -> frontend; rest -> backend)
│   ├── httproute.yaml         # optional Gateway API HTTPRoute, same routing, attaches to an existing Gateway
│   ├── networkpolicy.yaml
│   ├── postgres/ statefulset, service, secret   # only when database.mode=bundled
│   ├── backend/  deployment, service (public), service-internal, hpa, pdb, servicemonitor
│   ├── frontend/ deployment, service, hpa, pdb
│   └── tests/test-connection.yaml
```
0.2 needs only a minimal subset (backend, bundled or external Postgres, routing, required Secrets, startup
migrations); the rest comes in 0.5. The chart generates no secrets (Argo CD renders without `lookup`); everything
comes from operator-provided Secrets, which the owner fills from Bitwarden.
